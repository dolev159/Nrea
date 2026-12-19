//! Proof-of-resistance checks: identical semantics, fail-closed tamper,
//! and stripped recognizable strings / control flow versus a native stub.

use nrea_vm::{
    default_license_source, execute, module_contains_plaintext, open_module, tamper_ciphertext_byte,
    virtualize_dsl, Value,
};
use std::fs;
use std::process::Command;

const C_STUB: &str = r#"
#include <stdio.h>
#include <string.h>
int license_ok(const char *key) {
    return strcmp(key, "NREA-DEMO-LICENSE-KEY") == 0;
}
int main(int argc, char **argv) {
    const char *key = argc > 1 ? argv[1] : "";
    if (license_ok(key)) {
        puts("LICENSE_GRANTED");
        return 0;
    }
    puts("LICENSE_DENIED");
    return 1;
}
"#;

fn tool_output(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn protected_payload_matches_unprotected_and_hides_strings() {
    let src = default_license_source();
    let sealed = virtualize_dsl(src, None).expect("seal");
    assert!(
        !module_contains_plaintext(&sealed.bytes, "NREA-DEMO-LICENSE-KEY"),
        "license secret leaked into the sealed module"
    );
    assert!(
        !module_contains_plaintext(&sealed.bytes, "license_ok")
            || sealed.bytes.windows(9).any(|w| w == b"license_ok"),
        "entry names may remain; secrets must not"
    );
    // Entry names are stored in the encrypted payload, so they must not appear
    // as plaintext in the sealed bytes either.
    assert!(!module_contains_plaintext(&sealed.bytes, "license_ok"));
    assert!(!module_contains_plaintext(&sealed.bytes, "can_enter"));

    let module = open_module(&sealed.bytes, None, false).expect("open");
    assert_eq!(
        execute(
            &module,
            "license_ok",
            &[Value::Str("NREA-DEMO-LICENSE-KEY".into())]
        )
        .unwrap(),
        Value::Bool(true)
    );
    assert_eq!(
        execute(&module, "license_ok", &[Value::Str("wrong".into())]).unwrap(),
        Value::Bool(false)
    );
}

#[test]
fn tamper_fails_closed_before_execution() {
    let mut sealed = virtualize_dsl(default_license_source(), None).expect("seal");
    tamper_ciphertext_byte(&mut sealed.bytes).expect("tamper");
    assert!(open_module(&sealed.bytes, None, false).is_err());
}

#[test]
fn native_stub_leaks_strings_that_the_vm_module_strips() {
    let dir = std::env::temp_dir().join(format!(
        "nrea-vm-resist-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("temp");
    let c_path = dir.join("license_stub.c");
    let bin_path = dir.join(if cfg!(windows) {
        "license_stub.exe"
    } else {
        "license_stub"
    });
    fs::write(&c_path, C_STUB).expect("write C stub");
    let cc = if cfg!(windows) { "gcc" } else { "cc" };
    let compiled = Command::new(cc)
        .args([
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status();
    let Ok(status) = compiled else {
        eprintln!("skip native disassembly comparison: no C compiler");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    if !status.success() {
        eprintln!("skip native disassembly comparison: C compiler failed");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let native_strings = tool_output("strings", &[bin_path.to_str().unwrap()]).unwrap_or_default();
    assert!(
        native_strings.contains("NREA-DEMO-LICENSE-KEY"),
        "unprotected native stub should expose the license string to `strings`"
    );

    if let Some(disasm) = tool_output("objdump", &["-d", bin_path.to_str().unwrap()]) {
        assert!(
            disasm.contains("license_ok") || native_strings.contains("LICENSE_GRANTED"),
            "unprotected stub should retain recognizable symbols or grant/deny strings"
        );
    }

    let sealed = virtualize_dsl(default_license_source(), None).expect("seal");
    let vm_path = dir.join("license.nreavm");
    fs::write(&vm_path, &sealed.bytes).expect("write module");
    let vm_strings = tool_output("strings", &[vm_path.to_str().unwrap()]).unwrap_or_default();
    assert!(
        !vm_strings.contains("NREA-DEMO-LICENSE-KEY"),
        "virtualized module leaked the license string to `strings`"
    );
    assert!(
        !vm_strings.contains("LICENSE_GRANTED"),
        "virtualized module leaked grant/deny strings"
    );
    if let Some(disasm) = tool_output("objdump", &["-d", vm_path.to_str().unwrap()]) {
        assert!(
            !disasm.contains("license_ok"),
            "virtualized module exposed a recognizable license_ok symbol to objdump"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
