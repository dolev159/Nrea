#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn completed(log: &str, summary: &str, case: &str) -> bool {
    log.lines().any(|line| line == summary) && log.contains(case)
}

#[test]
fn empty_or_skipped_suites_do_not_prove_interoperability() {
    assert!(!completed("Ran 0 tests\nOK", "OK", "test_signed"));
    assert!(!completed("test_signed\nOK (skipped=1)", "OK", "test_signed"));
    assert!(!completed("# tests 0\n# skipped 0", "# skipped 0", "signed"));
    assert!(completed("test_signed ... ok\nOK", "OK", "test_signed"));
    assert!(completed("ok 1 - signed\n# skipped 0", "# skipped 0", "signed"));
}

fn replay(runtime: &str, arguments: &[&str], summary: &str, case: &str) {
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
    let passed = completed(&stdout, summary, case) || completed(&stderr, summary, case);
    assert!(
        result.status.success() && passed,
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
            "canonicalManifestBytes matches nrea output including unicode paths",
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
                "-v",
                "integrations/python-verifier/test_verify_manifest.py",
            ],
            "OK",
            "test_valid_signed_artifact_trusted",
        );
    }
}
