#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

#[test]
fn managed_verifiers_require_supported_envelopes() {
    let ready = Command::new("javac").arg("-version").output();
    let sdk = Command::new("dotnet").arg("--list-sdks").output();
    let python = Command::new("python3")
        .args(["-c", "import cryptography"])
        .output();
    let dotnet = sdk.is_ok_and(|output| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.starts_with("10."))
    });
    if !dotnet
        || !ready.is_ok_and(|output| output.status.success())
        || !python.is_ok_and(|output| output.status.success())
    {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "Linux Actions requires javac, .NET 10 and Python cryptography"
        );
        eprintln!("Managed envelope replay not measured: prerequisites missing");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = Command::new("python3")
        .current_dir(root)
        .args(["scripts/test_managed_envelopes.py", "-v"])
        .output()
        .expect("run managed verifier matrix");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        result.status.success() && stderr.contains("test_schema_version"),
        "{}\n{stderr}",
        String::from_utf8_lossy(&result.stdout)
    );
}
