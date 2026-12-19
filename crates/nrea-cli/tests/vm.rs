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

#[test]
fn protect_vm_hardens_native_elf_and_detects_tamper() {
    let work = temp("native");
    let source = work.join("src");
    fs::create_dir_all(source.join("bin")).unwrap();
    fs::write(
        source.join("logic.nrea"),
        "fn check_license(code) {\n  if code == 424242 {\n    return 1\n  }\n  return 0\n}\n",
    )
    .unwrap();
    let elf = nrea_vm::native::encode_elf_fixture("NREA-DEBUG-MARKER", "secret_symbol");
    fs::write(source.join("bin/game.bin"), &elf).unwrap();

    let key = work.join("private.json");
    let public = work.join("public.json");
    let output = work.join("protected");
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
    assert!(keygen.status.success());

    let protect = Command::new(nrea())
        .args([
            "--no-config",
            "protect",
            source.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--vm",
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        matches!(protect.status.code(), Some(0) | Some(1)),
        "protect --vm failed: {}\n{}",
        String::from_utf8_lossy(&protect.stdout),
        String::from_utf8_lossy(&protect.stderr)
    );
    assert!(output.join("nrea-native-integrity.json").is_file());
    let hardened = fs::read(output.join("bin/game.bin")).unwrap();
    assert!(!hardened.windows(17).any(|w| w == b"NREA-DEBUG-MARKER"));
    assert!(!hardened.windows(13).any(|w| w == b"secret_symbol"));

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

    let mut tampered = hardened;
    tampered[0] ^= 0x01;
    fs::write(output.join("bin/game.bin"), tampered).unwrap();
    let failed = Command::new(nrea())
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
    assert_eq!(failed.status.code(), Some(1));
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn protect_vm_hardens_pe_and_macho_and_detects_tamper() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let work = temp("native-pe-macho");
    let source = work.join("src");
    fs::create_dir_all(source.join("bin")).unwrap();
    fs::write(
        source.join("logic.nrea"),
        "fn check_license(code) {\n  if code == 424242 {\n    return 1\n  }\n  return 0\n}\n",
    )
    .unwrap();
    fs::copy(
        fixtures.join("native-audit-demo/release/baseline/win/native-audit-debug.exe"),
        source.join("bin/game.exe"),
    )
    .unwrap();
    fs::copy(
        fixtures.join("macho-audit-demo/release/baseline/macho/native-audit-debug.macho"),
        source.join("bin/game.macho"),
    )
    .unwrap();
    let mut macho_src = fs::read(source.join("bin/game.macho")).unwrap();
    let macho_marker = b"NREA-MACHO-DWARF";
    macho_src[624..624 + macho_marker.len()].copy_from_slice(macho_marker);
    fs::write(source.join("bin/game.macho"), macho_src).unwrap();

    let key = work.join("private.json");
    let public = work.join("public.json");
    let output = work.join("protected");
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
    assert!(keygen.status.success());

    let protect = Command::new(nrea())
        .args([
            "--no-config",
            "protect",
            source.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--vm",
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        matches!(protect.status.code(), Some(0) | Some(1)),
        "protect --vm failed: {}\n{}",
        String::from_utf8_lossy(&protect.stdout),
        String::from_utf8_lossy(&protect.stderr)
    );
    let pe = fs::read(output.join("bin/game.exe")).unwrap();
    let macho = fs::read(output.join("bin/game.macho")).unwrap();
    assert!(!pe
        .windows(b"native-audit-debug.pdb".len())
        .any(|w| w == b"native-audit-debug.pdb"));
    assert!(!macho
        .windows(b"NREA-MACHO-DWARF".len())
        .any(|w| w == b"NREA-MACHO-DWARF"));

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

    let mut tampered = pe;
    tampered[0] ^= 0x01;
    fs::write(output.join("bin/game.exe"), tampered).unwrap();
    let failed = Command::new(nrea())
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
    assert_eq!(failed.status.code(), Some(1));
    let _ = fs::remove_dir_all(&work);
}
