//! Encrypted, signed virtualized module format (`*.nreavm`).

use crate::compile::{encode_program, EncodedFunction, EncodedProgram};
use crate::dsl::compile_dsl;
use crate::guards::{sha256_hex, verify_checksum};
use crate::ir::{eval_program, Program, Value};
use crate::js::{compile_js, looks_like_vm_js};
use crate::opcode::OpcodeMap;
use crate::runtime::{run_encoded, RunOptions};
use crate::wasm::compile_wasm;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::SysRng;
use nrea_assets::{decrypt_bytes, encrypt_bytes, generate_asset_key};
use nrea_core::fsutil::sha256_bytes;
use nrea_core::json::parse_unique_json_bytes;
use rand_core::{Rng, UnwrapErr};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const MODULE_MAGIC: &[u8; 8] = b"NREAVM1\n";
pub const MODULE_AAD: &[u8] = b"nrea-vm-module/v1";
/// Hard cap on a virtualized module file, including envelope overhead.
pub const MAX_MODULE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 4096;
const MAX_STRINGS: usize = 65_536;
const MAX_DISPATCH_TABLES: usize = 4096;
const MAX_FUNCTION_CODE_BYTES: usize = 1_048_576;
const MAX_TOTAL_CODE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Payload {
    seed_hex: String,
    opcode_map_hex: String,
    checksum: String,
    strings: Vec<String>,
    functions: Vec<PayloadFunction>,
    dispatch_tables: Vec<Vec<(u64, u32)>>,
    #[serde(default)]
    memory_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PayloadFunction {
    name: String,
    arity: u8,
    locals: u8,
    code_hex: String,
}

#[derive(Debug, Clone)]
pub struct CompiledModule {
    pub bytes: Vec<u8>,
    pub public_key_hex: String,
}

pub fn compile_source(path: &Path, source: &[u8]) -> Result<Program, String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if name.ends_with(".nrea") {
        let text = std::str::from_utf8(source).map_err(|_| "DSL source is not UTF-8")?;
        return compile_dsl(text);
    }
    if name.ends_with(".wasm") {
        return compile_wasm(source);
    }
    if name.ends_with(".js") {
        let text = std::str::from_utf8(source).map_err(|_| "JS source is not UTF-8")?;
        if looks_like_vm_js(text) {
            return compile_js(text);
        }
        return Err("JS file is not marked with // nrea-vm".into());
    }
    Err(format!(
        "unsupported virtualizer input '{}': expected .nrea, marked .js, or .wasm",
        path.display()
    ))
}

fn payload_from_encoded(encoded: &EncodedProgram) -> Result<Payload, String> {
    let mut payload = Payload {
        seed_hex: hex::encode(encoded.seed),
        opcode_map_hex: hex::encode(encoded.map.to_bytes()),
        checksum: String::new(),
        strings: encoded.strings.clone(),
        functions: encoded
            .functions
            .iter()
            .map(|f| PayloadFunction {
                name: f.name.clone(),
                arity: f.arity,
                locals: f.locals,
                code_hex: hex::encode(&f.code),
            })
            .collect(),
        dispatch_tables: encoded.dispatch_tables.clone(),
        memory_hex: hex::encode(&encoded.memory),
    };
    let tmp = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    payload.checksum = sha256_hex(&tmp);
    Ok(payload)
}

/// Compile using a recoverable wrapped key: header stores wrap and `aes_key XOR wrap`.
pub fn seal_program(program: &Program, signing_key: &SigningKey) -> Result<CompiledModule, String> {
    let encoded = encode_program(program)?;
    let payload = payload_from_encoded(&encoded)?;
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;

    let aes_key = generate_asset_key();
    let mut wrap = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut wrap);
    let mut wrapped_key = [0u8; 32];
    for i in 0..32 {
        wrapped_key[i] = aes_key[i] ^ wrap[i];
    }
    let envelope = encrypt_bytes(&payload_bytes, &aes_key, MODULE_AAD)?;
    let envelope_json = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;

    let mut body = Vec::new();
    body.extend_from_slice(MODULE_MAGIC);
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&wrap);
    body.extend_from_slice(&wrapped_key);
    let verifying = signing_key.verifying_key();
    body.extend_from_slice(verifying.as_bytes());
    body.extend_from_slice(&(envelope_json.len() as u32).to_le_bytes());
    body.extend_from_slice(&envelope_json);
    let sig = signing_key.sign(&body);
    body.extend_from_slice(&sig.to_bytes());
    Ok(CompiledModule {
        bytes: body,
        public_key_hex: hex::encode(verifying.as_bytes()),
    })
}

pub fn open_module(
    bytes: &[u8],
    trusted_key: Option<&VerifyingKey>,
) -> Result<EncodedProgram, String> {
    // magic8 + ver2 + wrap32 + wrapped_key32 + pk32 + len4 + env + sig64
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return Err(format!(
            "virtualized module exceeds size limit ({MAX_MODULE_BYTES} bytes)"
        ));
    }
    if bytes.len() < 8 + 2 + 32 + 32 + 32 + 4 + 64 {
        return Err("truncated virtualized module".into());
    }
    if &bytes[..8] != MODULE_MAGIC {
        return Err("not an NREA virtualized module".into());
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().map_err(|_| "bad version")?);
    if version != 1 {
        return Err(format!("unsupported virtualized module version {version}"));
    }
    let mut wrap = [0u8; 32];
    wrap.copy_from_slice(&bytes[10..42]);
    let mut wrapped_key = [0u8; 32];
    wrapped_key.copy_from_slice(&bytes[42..74]);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&bytes[74..106]);
    let env_len =
        u32::from_le_bytes(bytes[106..110].try_into().map_err(|_| "bad length")?) as usize;
    let env_start = 110usize;
    let env_end = env_start
        .checked_add(env_len)
        .ok_or("module length overflow")?;
    if env_end + 64 != bytes.len() {
        return Err("virtualized module length does not match header".into());
    }
    let signed = &bytes[..env_end];
    let sig_bytes: [u8; 64] = bytes[env_end..]
        .try_into()
        .map_err(|_| "truncated signature")?;
    let verifying = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid module public key")?;
    if let Some(trusted) = trusted_key {
        if trusted.as_bytes() != verifying.as_bytes() {
            return Err("module public key does not match the trusted key".into());
        }
    }
    verifying
        .verify(signed, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| "Ed25519 module signature verification failed")?;

    let mut aes_key = [0u8; 32];
    for i in 0..32 {
        aes_key[i] = wrapped_key[i] ^ wrap[i];
    }
    let plaintext = decrypt_bytes(&bytes[env_start..env_end], &aes_key, MODULE_AAD)?;
    let payload: Payload =
        parse_unique_json_bytes(&plaintext).map_err(|e| format!("invalid module payload: {e}"))?;
    let recorded = payload.checksum.clone();
    let mut for_sum = payload.clone();
    for_sum.checksum.clear();
    let tmp = serde_json::to_vec(&for_sum).map_err(|e| e.to_string())?;
    verify_checksum(&tmp, &recorded)?;
    encoded_from_payload(&payload)
}

fn encoded_from_payload(payload: &Payload) -> Result<EncodedProgram, String> {
    if payload.functions.len() > MAX_FUNCTIONS {
        return Err(format!(
            "module declares {} functions (limit {MAX_FUNCTIONS})",
            payload.functions.len()
        ));
    }
    if payload.strings.len() > MAX_STRINGS {
        return Err(format!(
            "module declares {} strings (limit {MAX_STRINGS})",
            payload.strings.len()
        ));
    }
    if payload.dispatch_tables.len() > MAX_DISPATCH_TABLES {
        return Err(format!(
            "module declares {} dispatch tables (limit {MAX_DISPATCH_TABLES})",
            payload.dispatch_tables.len()
        ));
    }
    let seed_bytes = hex::decode(&payload.seed_hex).map_err(|_| "invalid seed")?;
    let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| "seed must be 32 bytes")?;
    let map_bytes = hex::decode(&payload.opcode_map_hex).map_err(|_| "invalid opcode map")?;
    let map = OpcodeMap::from_bytes(&map_bytes)?;
    let mut functions = Vec::new();
    let mut total_code = 0usize;
    for f in &payload.functions {
        let code = hex::decode(&f.code_hex).map_err(|_| "invalid function bytecode")?;
        if code.len() > MAX_FUNCTION_CODE_BYTES {
            return Err(format!(
                "function '{}' bytecode exceeds limit ({MAX_FUNCTION_CODE_BYTES} bytes)",
                f.name
            ));
        }
        total_code = total_code
            .checked_add(code.len())
            .ok_or("module bytecode size overflow")?;
        if total_code > MAX_TOTAL_CODE_BYTES {
            return Err(format!(
                "module bytecode exceeds total limit ({MAX_TOTAL_CODE_BYTES} bytes)"
            ));
        }
        functions.push(EncodedFunction {
            name: f.name.clone(),
            arity: f.arity,
            locals: f.locals,
            code,
        });
    }
    Ok(EncodedProgram {
        seed,
        map,
        functions,
        strings: payload.strings.clone(),
        dispatch_tables: payload.dispatch_tables.clone(),
        memory: if payload.memory_hex.is_empty() {
            Vec::new()
        } else {
            hex::decode(&payload.memory_hex).map_err(|_| "invalid scratch memory")?
        },
    })
}

pub fn run_module(
    bytes: &[u8],
    func: &str,
    args: &[Value],
    trusted_key: Option<&VerifyingKey>,
    options: &RunOptions,
) -> Result<Value, String> {
    let program = open_module(bytes, trusted_key)?;
    run_encoded(&program, func, args, options)
}

pub fn compile_file(
    input: &Path,
    output: &Path,
    signing_key: &SigningKey,
) -> Result<CompiledModule, String> {
    let source = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let program = compile_source(input, &source)?;
    let module = seal_program(&program, signing_key)?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    fs::write(output, &module.bytes).map_err(|e| format!("write {}: {e}", output.display()))?;
    Ok(module)
}

pub fn unprotected_eval(path: &Path, func: &str, args: &[Value]) -> Result<Value, String> {
    let source = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let program = compile_source(path, &source)?;
    eval_program(&program, func, args)
}

pub fn module_sha256(bytes: &[u8]) -> String {
    sha256_bytes(bytes)
}

/// Static inspection helper: true when `needle` occurs in the module bytes.
pub fn module_contains(bytes: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    bytes.windows(needle.len()).any(|w| w == needle)
}
