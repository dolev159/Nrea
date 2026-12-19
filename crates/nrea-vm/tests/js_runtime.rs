//! Execute a sealed module with the generated Node.js interpreter.

use nrea_vm::{default_license_source, emit_js_runtime, virtualize_dsl};
use std::fs;
use std::process::Command;

#[test]
fn generated_js_runtime_matches_native_license_check() {
    if Command::new("node").arg("--version").output().is_err() {
        panic!("node is required to verify the generated JS VM runtime");
    }
    let dir = std::env::temp_dir().join(format!(
        "nrea-vm-js-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("temp");
    let sealed = virtualize_dsl(default_license_source(), None).expect("seal");
    let module = dir.join("license.nreavm");
    fs::write(&module, &sealed.bytes).expect("write module");
    let runtime = dir.join("nrea-vm-runtime.js");
    fs::write(
        &runtime,
        emit_js_runtime(module.to_str().expect("utf8 path")),
    )
    .expect("write js");

    let ok = Command::new("node")
        .args([
            runtime.to_str().unwrap(),
            "license_ok",
            "NREA-DEMO-LICENSE-KEY",
        ])
        .output()
        .expect("node");
    assert!(
        ok.status.success(),
        "js runtime failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "true");

    let bad = Command::new("node")
        .args([runtime.to_str().unwrap(), "license_ok", "wrong"])
        .output()
        .expect("node");
    assert!(bad.status.success());
    assert_eq!(String::from_utf8_lossy(&bad.stdout).trim(), "false");

    let _ = fs::remove_dir_all(&dir);
}
