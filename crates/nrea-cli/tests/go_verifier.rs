#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

#[test]
fn go_verifies_rust_signed_release_when_toolchain_available() {
    let version = Command::new("go")
        .env("GOTOOLCHAIN", "local")
        .arg("version")
        .output();
    let Ok(version) = version else {
        eprintln!("Go not installed; SDK interoperability not measured");
        return;
    };
    let output = String::from_utf8_lossy(&version.stdout);
    let minor = output
        .split_whitespace()
        .find_map(|word| word.strip_prefix("go1."))
        .and_then(|suffix| suffix.split('.').next())
        .and_then(|component| component.parse::<u32>().ok());
    if !matches!(minor, Some(24..)) {
        eprintln!("Go 1.24+ required; SDK interoperability not measured");
        return;
    }
    let module = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/go-verifier");
    let run = Command::new("go")
        .current_dir(module)
        .env("GOTOOLCHAIN", "local")
        .env("GOWORK", "off")
        .env("GOPROXY", "off")
        .env("NREA_CLI", env!("CARGO_BIN_EXE_nrea"))
        .args(["test", "-count=1", "-v", "-run", "^TestRustInterop$"])
        .output()
        .expect("run Go SDK interoperability test");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.contains("--- PASS: TestRustInterop"),
        "Go SDK interoperability failed: {stdout} {}",
        String::from_utf8_lossy(&run.stderr)
    );
}
