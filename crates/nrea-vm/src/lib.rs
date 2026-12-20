//! Custom bytecode virtualizer and runtime protection for NREA.
//!
//! Critical logic is compiled to a per-build randomized instruction set,
//! encrypted with AES-256-GCM through `nrea-assets`, and signed with Ed25519.
//! The runtime interpreter fails closed on tampering, checksum mismatch, or
//! (when requested) an attached debugger.

pub mod compile;
pub mod dsl;
pub mod guards;
pub mod ir;
pub mod js;
pub mod module;
pub mod native;
pub mod opcode;
pub mod release;
pub mod runtime;
pub mod wasm;

pub use guards::{
    debugger_present, debugger_probe, enforce_runtime, sha256_hex, verify_checksum, DebuggerProbe,
};
pub use ir::{eval_program, Program, Value};
pub use module::{
    compile_file, compile_source, module_contains, module_sha256, open_module, run_module,
    seal_program, unprotected_eval, CompiledModule, MAX_MODULE_BYTES, MODULE_MAGIC,
};
pub use native::{
    harden_native_release, verify_native_release, NativeIntegrityManifest, NATIVE_MANIFEST_FILE,
};
pub use release::{find_virtualizable, virtualize_release, VirtualizeReport, VirtualizedModule};
pub use runtime::{run_encoded, RunOptions};

/// Parse a CLI argument as i64 when possible, otherwise as a string.
pub fn parse_arg(text: &str) -> Value {
    if let Ok(v) = text.parse::<i64>() {
        Value::I64(v)
    } else {
        Value::Str(text.to_string())
    }
}

pub fn format_value(value: &Value) -> String {
    match value {
        Value::I64(v) => v.to_string(),
        Value::Str(s) => s.clone(),
    }
}
