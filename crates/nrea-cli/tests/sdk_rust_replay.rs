#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn replay(runtime: &str, arguments: &[&str], witness: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cli = Path::new(env!("CARGO_BIN_EXE_nrea"));
    assert!(cli.is_file(), "Cargo did not build nrea");
    let result = Command::new(runtime)
        .current_dir(root)
        .env("NREA_BIN", cli)
        .args(arguments)
        .output()
        .expect("launch SDK verifier tests");
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut lines = stdout.lines().chain(stderr.lines());
    let completed = lines.any(|line| line == witness);
    assert!(
        result.status.success() && completed,
        "{runtime} did not pass its signed CLI replay: {stdout}\n{stderr}"
    );
}

fn available(runtime: &str, arguments: &[&str]) -> bool {
    let ready = Command::new(runtime)
        .args(arguments)
        .output()
        .is_ok_and(|output| output.status.success());
    if !ready {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "missing {runtime} SDK replay prerequisites on Linux CI"
        );
        eprintln!("{runtime} SDK replay not measured: prerequisites unavailable");
    }
    ready
}

#[test]
fn node_verifies_cargo_signed_release() {
    if available("node", &["--version"]) {
        replay(
            "node",
            &[
                "--test",
                "--test-reporter=tap",
                "integrations/javascript/verify-manifest.test.mjs",
            ],
            "# skipped 0",
        );
    }
}

#[test]
fn python_verifies_cargo_signed_release() {
    if available(
        "python3",
        &[
            "-c",
            "from cryptography.hazmat.primitives.asymmetric import ed25519",
        ],
    ) {
        replay(
            "python3",
            &[
                "-m",
                "unittest",
                "integrations/python-verifier/test_verify_manifest.py",
            ],
            "OK",
        );
    }
}
