//! Equivalence, fail-closed tamper, and static-inspection resistance tests.

use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use nrea_vm::dsl::compile_dsl;
use nrea_vm::ir::{eval_program, Value};
use nrea_vm::js::compile_js;
use nrea_vm::module::{compile_source, module_contains, open_module, run_module, seal_program};
use nrea_vm::runtime::RunOptions;
use nrea_vm::wasm::{compile_wasm, encode_i32_binop_module, encode_license_wasm};
use rand_core::UnwrapErr;
use std::path::Path;

const LICENSE_DSL: &str = r#"
const LICENSE_TOKEN = "NREA-DEMO-LICENSE-OK"
fn check_license(code) {
  if code == 424242 {
    return 1
  }
  return 0
}
fn loot_tier(score) {
  if score > 9000 {
    return 3
  }
  if score > 100 {
    return 2
  }
  return 1
}
"#;

fn sign_key() -> SigningKey {
    SigningKey::generate(&mut UnwrapErr(SysRng))
}

#[test]
fn dsl_protected_matches_unprotected() {
    let program = compile_dsl(LICENSE_DSL).expect("dsl");
    let key = sign_key();
    let module = seal_program(&program, &key).expect("seal");
    let opts = RunOptions::default();
    for (func, arg, expect) in [
        ("check_license", 424242, 1),
        ("check_license", 7, 0),
        ("loot_tier", 9001, 3),
        ("loot_tier", 101, 2),
        ("loot_tier", 3, 1),
    ] {
        let plain = eval_program(&program, func, &[Value::I64(arg)]).unwrap();
        let virt = run_module(
            &module.bytes,
            func,
            &[Value::I64(arg)],
            Some(&key.verifying_key()),
            &opts,
        )
        .unwrap();
        assert_eq!(plain, Value::I64(expect), "unprotected {func}({arg})");
        assert_eq!(virt, plain, "virtualized {func}({arg})");
    }
}

#[test]
fn js_and_wasm_protected_match_unprotected() {
    let js = r#"
// nrea-vm
function checkLicense(code) {
  if (code === 424242) {
    return 1;
  }
  return 0;
}
"#;
    let js_prog = compile_js(js).unwrap();
    let wasm = encode_license_wasm();
    let wasm_prog = compile_wasm(&wasm).unwrap();
    let add = encode_i32_binop_module("add", 0x6a);
    let add_prog = compile_wasm(&add).unwrap();
    let key = sign_key();
    let opts = RunOptions::default();

    let js_mod = seal_program(&js_prog, &key).unwrap();
    let wasm_mod = seal_program(&wasm_prog, &key).unwrap();
    let add_mod = seal_program(&add_prog, &key).unwrap();

    assert_eq!(
        run_module(
            &js_mod.bytes,
            "checkLicense",
            &[Value::I64(424242)],
            None,
            &opts
        )
        .unwrap(),
        eval_program(&js_prog, "checkLicense", &[Value::I64(424242)]).unwrap()
    );
    assert_eq!(
        run_module(
            &wasm_mod.bytes,
            "check_license",
            &[Value::I64(1)],
            None,
            &opts
        )
        .unwrap(),
        Value::I64(0)
    );
    assert_eq!(
        run_module(
            &add_mod.bytes,
            "add",
            &[Value::I64(20), Value::I64(22)],
            None,
            &opts
        )
        .unwrap(),
        Value::I64(42)
    );
}

#[test]
fn single_byte_tamper_fails_closed() {
    let program = compile_dsl(LICENSE_DSL).unwrap();
    let key = sign_key();
    let module = seal_program(&program, &key).unwrap();
    let mut tampered = module.bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let err = run_module(
        &tampered,
        "check_license",
        &[Value::I64(424242)],
        Some(&key.verifying_key()),
        &RunOptions::default(),
    )
    .expect_err("tamper must fail");
    assert!(
        err.contains("signature")
            || err.contains("authentication")
            || err.contains("checksum")
            || err.contains("length")
            || err.contains("truncated")
            || err.contains("invalid"),
        "unexpected error: {err}"
    );

    let mut header_tamper = module.bytes.clone();
    header_tamper[12] ^= 0xff;
    assert!(open_module(&header_tamper, Some(&key.verifying_key())).is_err());
}

#[test]
fn static_inspection_hides_strings_and_source_structure() {
    let program = compile_dsl(LICENSE_DSL).unwrap();
    let key = sign_key();
    let module = seal_program(&program, &key).unwrap();
    for needle in [
        b"NREA-DEMO-LICENSE-OK".as_slice(),
        b"check_license".as_slice(),
        b"loot_tier".as_slice(),
        b"LICENSE_TOKEN".as_slice(),
        b"if code ==".as_slice(),
        b"fn check_license".as_slice(),
    ] {
        assert!(
            !module_contains(&module.bytes, needle),
            "protected module still contains {:?}",
            String::from_utf8_lossy(needle)
        );
    }
    assert!(module_contains(&module.bytes, b"NREAVM1\n"));
}

#[test]
fn per_build_opcode_maps_differ() {
    let program = compile_dsl(LICENSE_DSL).unwrap();
    let key = sign_key();
    let a = seal_program(&program, &key).unwrap();
    let b = seal_program(&program, &key).unwrap();
    assert_ne!(
        a.bytes, b.bytes,
        "two builds must not produce identical modules"
    );
    let pa = open_module(&a.bytes, None).unwrap();
    let pb = open_module(&b.bytes, None).unwrap();
    assert_ne!(pa.map.encode, pb.map.encode);
}

#[test]
fn compile_source_dispatches_by_extension() {
    let program = compile_source(Path::new("license.nrea"), LICENSE_DSL.as_bytes()).unwrap();
    assert!(program.function_index("check_license").is_some());
}

#[test]
fn debugger_guard_is_queryable() {
    assert!(
        !nrea_vm::debugger_present(),
        "unit tests must run without an attached debugger"
    );
    nrea_vm::enforce_runtime(false).unwrap();
    nrea_vm::enforce_runtime(true).unwrap();
}

#[test]
fn strict_runtime_fails_closed_when_debugger_is_present() {
    let err = nrea_vm::guards::enforce_runtime_checked(true, true).unwrap_err();
    assert!(err.contains("debugger attached"));
    nrea_vm::guards::enforce_runtime_checked(true, false).unwrap();
    nrea_vm::guards::enforce_runtime_checked(false, true).unwrap();
    let unknown =
        nrea_vm::guards::enforce_runtime_probe(true, nrea_vm::DebuggerProbe::Unknown).unwrap_err();
    assert!(unknown.contains("debugger probe unavailable"));
}

#[test]
fn i64_bitwise_memory_and_multifunction_roundtrip() {
    let src = r#"
memory 65536
fn mix(a, b) {
  return ((a * 1000000007) + b) ^ 6510615555426900570
}
fn store_and_load(v) {
  mem_store64(16, v)
  mem_store8(8, 90)
  return mem_load64(16) + mem_load8(8)
}
fn check_license(code) {
  if mix(code, 7) == mix(424242, 7) {
    return store_and_load(1)
  }
  return 0
}
"#;
    let program = compile_dsl(src).expect("dsl");
    let key = sign_key();
    let module = seal_program(&program, &key).expect("seal");
    let opts = RunOptions::default();
    let plain_ok = eval_program(&program, "check_license", &[Value::I64(424242)]).unwrap();
    let virt_ok = run_module(
        &module.bytes,
        "check_license",
        &[Value::I64(424242)],
        Some(&key.verifying_key()),
        &opts,
    )
    .unwrap();
    assert_eq!(plain_ok, virt_ok);
    assert_eq!(plain_ok, Value::I64(91));
    let plain_bad = eval_program(&program, "check_license", &[Value::I64(1)]).unwrap();
    assert_eq!(plain_bad, Value::I64(0));

    let oob = r#"
fn boom() {
  return mem_load8(70000)
}
"#;
    let bad = compile_dsl(oob).unwrap();
    let err = eval_program(&bad, "boom", &[]).unwrap_err();
    assert!(err.contains("out of bounds"), "{err}");

    let bits = r#"
fn bits(x) {
  return (((x & 255) | 256) ^ 15) + ((~1) & 7) + (x << 2) + (x >> 1)
}
"#;
    let bitprog = compile_dsl(bits).unwrap();
    let got = eval_program(&bitprog, "bits", &[Value::I64(8)]).unwrap();
    // (8 & 255) = 8; | 256 = 264; ^ 15 = 263
    // (~1) & 7 = 6
    // 8 << 2 = 32; 8 >> 1 = 4
    // 263 + 6 + 32 + 4 = 305
    assert_eq!(got, Value::I64(305));

    let wide = r#"
fn wide(x) {
  return (x * 1000000007) + 5000000000
}
"#;
    let wideprog = compile_dsl(wide).unwrap();
    let wide_plain = eval_program(&wideprog, "wide", &[Value::I64(9)]).unwrap();
    let wide_mod = seal_program(&wideprog, &key).unwrap();
    let wide_virt = run_module(
        &wide_mod.bytes,
        "wide",
        &[Value::I64(9)],
        Some(&key.verifying_key()),
        &opts,
    )
    .unwrap();
    assert_eq!(wide_plain, wide_virt);
    assert_eq!(wide_plain, Value::I64(9 * 1000000007 + 5000000000));
}

#[test]
fn wasm_i64_memory_and_calls_lift() {
    let wasm = nrea_vm::wasm::encode_i64_memory_call_module();
    let program = compile_wasm(&wasm).expect("lift i64 wasm");
    let key = sign_key();
    let module = seal_program(&program, &key).unwrap();
    let opts = RunOptions::default();
    let plain = eval_program(&program, "run", &[Value::I64(5)]).unwrap();
    let virt = run_module(&module.bytes, "run", &[Value::I64(5)], None, &opts).unwrap();
    assert_eq!(plain, virt);
    assert_eq!(plain, Value::I64(0x100000006));
}
