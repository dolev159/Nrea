//! Custom bytecode virtualizer and runtime integrity guards for NREA.
//!
//! Critical logic (license checks, game rules, auth routines) is compiled to a
//! per-build randomized instruction set, encrypted with AES-256-GCM, and
//! executed by a flattened interpreter. Modules fail closed on checksum or
//! signature errors. This raises reverse-engineering cost; it does not make
//! client-side analysis impossible.

pub mod compiler;
pub mod guards;
pub mod js;
pub mod module;
pub mod opcode;
pub mod protect;
mod rand;
pub mod runtime;
pub mod value;

pub use compiler::{assemble, compile_dsl, eval_dsl, CompiledProgram};
pub use guards::{host_platform, verify_module_file, verify_runtime_image};
pub use js::{emit_js_runtime, write_js_runtime};
pub use module::{
    module_contains_plaintext, open_module, seal_program, tamper_ciphertext_byte, ModuleBytes,
    VmModule, MODULE_MAGIC,
};
pub use protect::{default_license_source, virtualize_directory, VmProtectReport};
pub use runtime::execute;
pub use value::Value;

use ed25519_dalek::SigningKey;
use std::path::Path;

/// Compile DSL source, seal it, and return module bytes.
pub fn virtualize_dsl(
    src: &str,
    signing_key: Option<&SigningKey>,
) -> Result<ModuleBytes, String> {
    let program = compile_dsl(src)?;
    seal_program(&program, signing_key, None)
}

/// Open a module from disk and execute one entry point.
pub fn execute_file(
    path: &Path,
    entry: &str,
    args: &[Value],
    trusted_public_key: Option<&[u8; 32]>,
    require_signature: bool,
) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read module {}: {e}", path.display()))?;
    let module = open_module(&bytes, trusted_public_key, require_signature)?;
    execute(&module, entry, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::eval_dsl;
    use rand_core_compat::random_signing_key;

    fn license_src() -> &'static str {
        default_license_source()
    }

    #[test]
    fn virtualized_license_matches_unprotected_oracle() {
        let src = license_src();
        let sealed = virtualize_dsl(src, None).expect("seal");
        assert!(!module_contains_plaintext(
            &sealed.bytes,
            "NREA-DEMO-LICENSE-KEY"
        ));
        let module = open_module(&sealed.bytes, None, false).expect("open");
        let ok = execute(
            &module,
            "license_ok",
            &[Value::Str("NREA-DEMO-LICENSE-KEY".into())],
        )
        .expect("exec");
        let oracle = eval_dsl(
            src,
            "license_ok",
            &[Value::Str("NREA-DEMO-LICENSE-KEY".into())],
        )
        .expect("oracle");
        assert_eq!(ok, oracle);
        let bad = execute(&module, "license_ok", &[Value::Str("nope".into())]).expect("exec");
        assert_eq!(bad, Value::Bool(false));
        let game = execute(
            &module,
            "can_enter",
            &[Value::Int(1000), Value::Int(2)],
        )
        .expect("game");
        assert_eq!(game, Value::Bool(true));
    }

    #[test]
    fn single_byte_tamper_fails_closed() {
        let mut sealed = virtualize_dsl(license_src(), None).expect("seal");
        tamper_ciphertext_byte(&mut sealed.bytes).expect("tamper");
        let err = open_module(&sealed.bytes, None, false).expect_err("must fail");
        assert!(
            err.contains("tamper") || err.contains("checksum") || err.contains("authentication"),
            "{err}"
        );
    }

    #[test]
    fn signed_module_rejects_wrong_key() {
        let sk = random_signing_key();
        let sealed = virtualize_dsl(license_src(), Some(&sk)).expect("seal");
        let pk = sk.verifying_key().to_bytes();
        open_module(&sealed.bytes, Some(&pk), true).expect("trusted");
        let other = random_signing_key();
        let other_pk = other.verifying_key().to_bytes();
        assert!(open_module(&sealed.bytes, Some(&other_pk), true).is_err());
    }
}

// Tiny helper so tests can mint keys without adding rand_core as a direct dep.
#[cfg(test)]
mod rand_core_compat {
    use super::*;
    pub fn random_signing_key() -> SigningKey {
        let mut seed = [0u8; 32];
        crate::rand::rand_bytes(&mut seed).expect("csprng");
        SigningKey::from_bytes(&seed)
    }
}
