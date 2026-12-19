//! CLI handlers for `nrea vm` and `nrea protect --vm`.

use nrea_core::fsutil::WalkOptions;
use nrea_core::policy::Policy;
use nrea_core::METADATA_PREFIX;
use nrea_integrity::{
    build_manifest, load_signing_key, sign_manifest, write_manifest, write_signature,
};
use nrea_vm::{
    compile_dsl, default_license_source, execute, open_module, seal_program, virtualize_directory,
    Value,
};
use std::fs;
use std::path::Path;

pub fn parse_arg(raw: &str) -> Value {
    if raw == "true" {
        return Value::Bool(true);
    }
    if raw == "false" {
        return Value::Bool(false);
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Value::Int(n);
    }
    Value::Str(raw.to_string())
}

pub fn cmd_compile(source: &Path, output: &Path, sign_key: Option<&Path>) -> Result<(), String> {
    let text =
        fs::read_to_string(source).map_err(|e| format!("read source {}: {e}", source.display()))?;
    let program = if source
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("nreasm"))
    {
        nrea_vm::assemble(&text)?
    } else {
        compile_dsl(&text)?
    };
    let signing = match sign_key {
        Some(p) => Some(load_signing_key(p)?),
        None => None,
    };
    let sealed = seal_program(&program, signing.as_ref(), None)?;
    if output.exists() {
        return Err(format!(
            "refusing to overwrite existing module: {}",
            output.display()
        ));
    }
    fs::write(output, &sealed.bytes).map_err(|e| format!("write {}: {e}", output.display()))?;
    println!(
        "wrote virtualized module {} (build {}, payload sha256 {})",
        output.display(),
        sealed.build_id_hex,
        sealed.payload_sha256
    );
    Ok(())
}

pub fn cmd_exec(
    module: &Path,
    entry: &str,
    args: &[String],
    public_key: Option<&str>,
    require_signature: bool,
) -> Result<Value, String> {
    let bytes = fs::read(module).map_err(|e| format!("read module {}: {e}", module.display()))?;
    let trusted = match public_key {
        Some(spec) => Some(load_trusted_key(spec)?),
        None => None,
    };
    let opened = open_module(&bytes, trusted.as_ref(), require_signature)?;
    let values: Vec<Value> = args.iter().map(|a| parse_arg(a)).collect();
    execute(&opened, entry, &values)
}

pub fn cmd_inspect(module: &Path) -> Result<(), String> {
    let bytes = fs::read(module).map_err(|e| format!("read module {}: {e}", module.display()))?;
    let opened = open_module(&bytes, None, false)?;
    println!("nrea-vm module {}", module.display());
    println!("  build_id: {}", hex::encode(opened.build_id));
    println!("  payload_sha256: {}", opened.payload_sha256);
    println!("  signed: {}", opened.signature.is_some());
    println!("  platform_guard: {}", nrea_vm::host_platform());
    println!("  entries:");
    for (name, offset, arity) in &opened.entries {
        println!("    {name} arity={arity} offset={offset}");
    }
    Ok(())
}

fn load_trusted_key(spec: &str) -> Result<[u8; 32], String> {
    let hex_str = if spec.len() == 64 && spec.bytes().all(|b| b.is_ascii_hexdigit()) {
        spec.to_string()
    } else {
        let text = fs::read_to_string(spec).map_err(|e| format!("read public key {spec}: {e}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("parse public key: {e}"))?;
        v.get("public_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| "public key file has no public_key field".to_string())?
            .to_string()
    };
    let bytes =
        hex::decode(hex_str.trim()).map_err(|_| "public key is not valid hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "ed25519 public key must be 32 bytes".to_string())
}

pub fn apply_vm_protect(
    output: &Path,
    policy: &Policy,
    sign_key: Option<&Path>,
    dry_run: bool,
) -> Result<nrea_vm::VmProtectReport, String> {
    if dry_run {
        println!(
            "dry-run: --vm would compile .nrea/.nreasm sources into encrypted .nreavm modules"
        );
        return Ok(nrea_vm::VmProtectReport {
            modules: Vec::new(),
            js_runtime: None,
            stripped_sources: Vec::new(),
        });
    }
    let signing = match sign_key {
        Some(p) => Some(load_signing_key(p)?),
        None => None,
    };
    let report = virtualize_directory(output, signing.as_ref(), false)?;
    if report.modules.is_empty() {
        // No sources present: still emit a default demo module only when the
        // staged tree already contains nrea-vm.default. That keeps protect --vm
        // a no-op on trees without VM sources rather than inventing files.
        return Ok(report);
    }
    refresh_manifest(output, policy, sign_key)?;
    println!(
        "vm: virtualized {} module(s); stripped {} plaintext source(s)",
        report.modules.len(),
        report.stripped_sources.len()
    );
    Ok(report)
}

fn refresh_manifest(output: &Path, policy: &Policy, sign_key: Option<&Path>) -> Result<(), String> {
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let prefix = if policy.protect.metadata_prefix.is_empty() {
        METADATA_PREFIX
    } else {
        policy.protect.metadata_prefix.as_str()
    };
    let manifest = build_manifest(output, prefix, &opts)?;
    write_manifest(output, &manifest)?;
    if let Some(key_path) = sign_key {
        let key = load_signing_key(key_path)?;
        let env = sign_manifest(&manifest, &key)?;
        write_signature(output, &env)?;
    }
    Ok(())
}

pub fn write_default_source(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("refusing to overwrite {}", path.display()));
    }
    fs::write(path, default_license_source()).map_err(|e| format!("write {}: {e}", path.display()))
}
